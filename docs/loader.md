# Loader

The translator turns one Android arm64 ELF file into one signed Mach-O
image; the runtime maps that image at the ELF's own addresses and runs it.
Both live in this repository: the translator in `crates/translate`
(host-neutral) and the loader in `crates/runtime` (Darwin backend).

```sh
anzu translate PROGRAM -o PROGRAM.anzu [--tp stub|sme]
codesign -s - PROGRAM.anzu
anzu run PROGRAM.anzu [ARGS...]
```

## Image layout

The output is an `MH_BUNDLE` for arm64. Its segments in the common case:

| Segment | Holds | Protection |
| --- | --- | --- |
| `__TEXT` | Mach-O header and load commands only | `r--` |
| `__ELF0`, `__ELF1`, … | one per ELF `PT_LOAD`, its bytes with code rewritten | the `PT_LOAD`'s |
| `__ANZU_STUBS` | per-site stubs the rewritten instructions branch to | `r-x` |
| `__ANZU_DATA` | slots the runtime fills before guest code runs | `rw-` |
| `__LINKEDIT` | symbol table and code signature | `r--` |

ELF address `v` sits at image address `0x4000 + v`, so the guest segments
and the stubs keep their distances and the runtime can map them at any
16 KiB-aligned load bias: an `ET_EXEC` at its link addresses, an `ET_DYN`
where the host has room. An `ET_EXEC` must avoid the host's own mappings:
on arm64 macOS the first 4 GiB, dyld's shared region up to 12 GiB, malloc's
randomly placed reservations below 63 GiB and a reserved range from 63 GiB
to 448 GiB are taken, so test programs link at 1 TiB (`0x10000000000`).
Android's own executables are all `ET_DYN`. Every guest segment starts its own file page, and
bytes past `p_filesz` in its last page are zero, as Linux would map them.

The runtime registers the embedded signature with `fcntl(F_ADDFILESIGS_RETURN)`
and maps each segment with `mmap(MAP_FIXED)`, as dyld does; dyld itself never
sees the image.

## Rewriting

The translator scans executable sections. AAELF64 `$x` and `$d` symbols
(including dotted suffixes) mark code and data until the next mapping
symbol in the same section. It preserves and reports an unknown prefix
before the first mapping. Without mappings it treats executable bytes as
code except for words referenced by A64 literal loads in the same range.
This keeps stripped functions translatable but can miss unreferenced
constants and jump tables. In a sectionless file the scan uses executable
loads minus the ELF and program headers and known metadata ranges.

Each instruction below is replaced by one instruction of the same size, so
nothing else in the code moves:

- `svc #0` becomes `b` to a stub that saves `x16` and `x30`, calls the
  runtime's system-call entry through the `syscall_entry` slot, restores
  them and branches back past the `svc`. The entry saves every other
  register, the flags and the vector registers, so a system call clobbers
  only `x0`, as on Linux.
- `mrs`/`msr` of `tpidr_el0` follow the [thread pointer](thread-pointer.md)
  design: with `--tp sme` they become the same access to `tpidr2_el0`; with
  `--tp stub` (the default) they become `b` to a stub that reads or writes
  the guest thread pointer in the host thread's TSD slot whose byte offset
  is in the `tp_tsd_offset` slot.
- `mrs` of `CTR_EL0`, `MIDR_EL1`, `MPIDR_EL1`, `REVIDR_EL1` and the named
  `ID_AA64*_EL1` registers become `b` to a three-instruction stub (`adrp`,
  `ldr`, `b`) that loads the runtime-filled value from the slot table in
  `__ANZU_DATA` (`nop` in place when the target is `xzr`). Unimplemented
  `ID_AA64*_EL1` reads and `mrs` of `TPIDR2_EL0`, `SVCR` and `TCO` become
  `mov Xt, #0` in place (`nop` for `xzr`). `msr` of `TPIDR2_EL0`, `SVCR`
  and `TCO`, and immediate `msr` to `SVCRSM`/`SVCRZA`/`SVCRSMZA`
  (`smstart`/`smstop`) and `TCO`, become `nop`.

The translator checks every instruction it emits and refuses to write an
image in which a `tpidr_el0` access or any of these disallowed
system-register accesses remains (outside the `tpidr2_el0` accesses it
just emitted in `--tp sme` mode). The runtime refuses to run a
`--tp sme` image on a host that fails the SME check.

Both the branch to a stub and its return must fit the signed 26-bit
word displacement of `b`. If the tail is too far, the translator uses free
16 KiB pages between loads. Widely separated groups of sites can use
additional executable segments (`__ANZU_B1`, …). All share the same slots.
Translation fails if there is no reachable free space or the slots are
outside the range of `adrp`.

## Libraries and the file system (M2)

`linker64` loads every dynamic program and library itself, from files, with
`mmap`. Darwin will not execute pages of an unsigned file, so the guest's
file system shows translated ELF files and the runtime serves their
executable pages from signed images.

- **Translated tree.** `anzu translate --tree ROOT -o OUT` translates every
  ELF file under `ROOT` that has executable code into two files:
  `OUT/elf/PATH`, the ELF the guest sees, and `OUT/image/PATH.anzu`, its
  Mach-O image. The guest ELF is the original with code rewritten and two
  or more new `PT_LOAD`s in address order, the stubs (`r-x`) and the slots
  (`rw-`), so `linker64`'s address-space reservation covers them. Its
  program header table moves behind the stubs, and the header's
  `e_phoff`/`e_phnum` with it, in the image too. The first stub segment starts
  past the original file, at the address its
  file offset implies, because `linker64` finds its own program headers at
  `base + e_phoff`.
- **Legacy VNDK.** Both tree translation and the survey skip and count
  arm64 ELF files under `/apex/com.android.vndk.v<version>/`. These libraries
  support older vendor images, and Anzu supplies its own Android 17 vendor layer.
- **Survey.** `anzu translate --tree ROOT --survey` translates in memory
  and fails on translation errors. Per file it reports byte size, rewritten
  sites, candidates left as metadata, mapped data, literals or unknowns,
  and byte distances from the first branching site to the first stub
  segment and from the farthest site to its own stub. In-place rewrites
  have no branch distance.
- **Self-checking code.** BoringSSL's FIPS module (`libcrypto.so`) checks an
  HMAC of its own code when it loads. The translator finds the module and
  its expected hash through the code that loads them (`crates/translate/src/fips.rs`)
  and stores the HMAC of the translated code in the hash's place.
- **Root.** `anzu run --root ROOT --translated OUT PATH` makes `ROOT` the
  guest's `/` and runs the image of guest path `PATH`. A path resolves inside the root, absolute symbolic links included,
  and a translated file in `OUT/elf` shadows the original. `/dev/null`,
  `/dev/zero`, `/dev/random` and `/dev/urandom` are the host's.
  `/dev/binder` is the runtime's binder device and `/dev/kmsg`, opened for
  writing, the runtime's standard error. The runtime also serves
  `/proc/self` (and a process's own `/proc/<pid>`), `attr/current` with
  the default SELinux context, `/proc/sys/kernel/random/boot_id`, and a
  permissive `/sys/fs/selinux` (`status`, `enforce`, `deny_unknown`).
  When the root has `system/etc/selinux/plat_property_contexts`, the
  runtime builds `/dev/__properties__` from it and the root's `build.prop`
  files at start; every guest maps the same pages, and the files are
  root's, read-only. A guest sets a property over
  `/dev/socket/property_service`, the only Unix socket so far, which the
  runtime answers as `init` does.
- **Mapping.** A guest `mmap` of a translated ELF at the file offset of an
  executable segment maps that segment of its image instead, after
  registering the image's signature; every other mapping comes from the
  guest ELF. When the slot segment is mapped, the runtime fills its slots.
- **Start.** For a dynamic program the runtime maps the program and its
  `PT_INTERP` the way Linux does and enters the interpreter with `AT_BASE`
  set; a static program is entered directly. Every image of one run uses
  the program's thread-pointer mode.
- **Test.** `tests/guest/mini-root.sh` copies `linker64`, bionic, `toybox`
  and `sh` with their libraries out of an unpacked system image;
  `tests/guest/check-root.sh` runs `tests/guest/dynamic.c` and
  `tests/guest/commands.list` from there.

## Signals and processes (M2)

Asynchronous delivery restores a stub's saved registers and stack before
building the frame, resuming at the rewritten site or the following
instruction according to whether the operation has taken effect.

- **Signals.** The runtime keeps each process's guest actions, and each
  guest thread's mask, alternate stack and pending signals in that thread's
  task (found through a host TSD key, which the system-call entry reads
  through `TPIDRRO_EL0` without a call). It installs a host handler for the
  Darwin signal behind every Linux signal the guest catches (`SIGTRAP`
  always). A signal that arrives in guest code is delivered at once: the
  host handler, on its own stack, writes the Linux `rt_sigframe` below the
  guest's stack pointer and points the interrupted context at the guest
  handler. One that arrives in runtime code (the task's `in_host`, set by
  the system-call entry) is pending and is delivered when the system call
  returns; an interrupted host call with `SA_RESTART` goes back to its
  `svc`, and one interrupted for a signal the guest is not handling restarts
  unseen. Signals Darwin lacks (real-time ones) reach only the process
  itself.
- **Context switches.** Entering a handler from runtime code and
  `rt_sigreturn` load a whole guest context through `brk #0xa27`
  (`anzu_switch_trap`), whose `SIGTRAP` handler writes the frame and the
  target registers into the context Darwin resumes. In `--tp sme` mode it
  also sets `TPIDR2_EL0`.
- **Processes.** `clone` without shared memory, and `vfork`'s
  `CLONE_VM | CLONE_VFORK`, run the child inside the same host process,
  with the parent's other threads stopped meanwhile. `execve`
  resolves the program in the guest root, follows `#!` lines, and replaces
  the program inside the same host process (`docs/processes.md`). `wait4`
  reports runtime children.
- **Test.** `tests/guest/signals.c` covers handlers, masks, the alternate
  stack, `sigsuspend`, restarts, `fork` with a copy of memory and a pipe,
  and wait statuses; `tests/guest/pthreads.c` forks beside running and
  blocked threads; `tests/guest/events.c` covers eventfd, timerfd and
  epoll, with waits ended by another thread, a timer and a signal;
  `commands.list` runs `sh` pipelines, command substitution, `trap`,
  background jobs and a `#!` script; `services.list` (macOS only) starts
  the image's `servicemanager`, which becomes the binder context manager.
