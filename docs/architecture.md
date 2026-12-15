# Architecture

Anzu runs an unmodified Android system image as ordinary processes of one iOS
app, on a stock device without JIT. No Linux kernel boots and no CPU is
emulated in the common path: Android's native code is translated ahead of time
into signed Mach-O images, and a runtime in the app answers the system calls
that code makes. Guest addresses are host addresses.

## Layers

From the top:

1. **Shell app.** The iOS (and, for development, macOS) app: the window,
   touch and keyboard input, file sharing, settings.
2. **Android system.** framework, `system_server`, services and apps, taken
   unchanged from an AOSP or LineageOS image of one Android major version
   (now Android 17, 16 KB pages).
3. **Vendor layer.** Anzu plays the Treble vendor: the HALs Android expects
   from a device. Graphics serves the image's gfxstream drivers over the
   virtio-gpu interface and renders through MoltenVK or KosmicKrisp on
   Metal, presenting to a `CAMetalLayer` ([graphics](graphics.md)). Audio,
   input and sensors are glue.
4. **ART.** Android 17's ART, built from the image's own sources with
   patches that move the managed heap above the low 4 GiB, which XNU keeps
   unmapped. Android's processes run it as a guest library:
   `libart.so`, built for bionic with the NDK (`art/bionic`), replaces the
   image's copy and is translated like the rest, one VM per guest process.
   A native Apple build of the same sources (`art/`, from
   [art-darwin](https://github.com/tiann/art-darwin)) provides the host
   `dex2oat` that writes the boot image and a reference for Java behaviour.
5. **Linux ABI runtime.** The "kernel" Android sees, inside one host process:
   processes and threads, file descriptors, a VFS (the image's root plus
   `/proc`, `/sys` and `/dev`), `mmap`, signals, futex, epoll, Unix sockets,
   binder, ashmem and memfd. The largest part of the project, written from
   scratch.
6. **Loader and translator.** Rewrites Android ELF shared objects and
   executables into signed Mach-O images: `svc #0` becomes a call into the
   runtime, every `tpidr_el0` access is rewritten (XNU keeps the CPU number
   there, see [thread pointer](thread-pointer.md)), and so are `x18` uses
   where the host needs it. A dynamic loader maps the result at the ELF's own addresses.
   Code that was not translated runs in an interpreter, slowly; its
   dispatcher hands control back to native code as soon as a branch target
   reaches a translated address, passing the full `#[repr(C)]` register
   state across the boundary.
   Aligned 16-byte reads rely on FEAT_LSE2 on Apple Silicon, and the
   interpreter validates both halves of a failed pair compare-and-swap
   before returning them. The local exclusive monitor compares the loaded
   value at store time. It misses a native store of the same value and
   changes that restore the original bytes (ABA), so guest STXR or STXP
   can incorrectly report success.

A build pipeline unpacks a system image, translates it, signs the result and
packages one app per ROM. An image it has not translated still runs, in the
interpreter.

## Contracts

- **Pages.** Guest and host pages are both 16 KB. The loader maps segments at
  their link-time offsets. A 4 KB-aligned app library relies on the 16 KB
  compatibility mode of Android's own linker, never on a software MMU.
- **Address space.** One host address space holds every guest process.
  Guest pointers are host pointers; isolation between guest processes is
  logical (per-process fd tables, credentials, address ranges), not enforced
  by hardware. The process model is in [processes](processes.md).
- **System calls.** The runtime implements the arm64 Linux syscall ABI with
  Linux's numbers and errno values, as bionic's UAPI headers define them
  (`crates/abi`). A translated `svc` arrives as a call with the guest's
  registers. There is no tagged-address ABI (`PR_SET_TAGGED_ADDR_CTRL`
  fails), because Darwin's own calls reject tagged pointers.
- **Host neutrality.** Runtime logic (fd tables, VFS, futex and binder
  semantics) is plain Rust that builds and tests on Linux; only a thin
  backend touches Darwin. That keeps most of the runtime testable in cloud CI.

## Workspace

| Crate | What it is |
| --- | --- |
| `crates/abi` (`anzu-abi`) | The arm64 Linux user ABI: syscall numbers now, structures as the runtime needs them. Host-neutral. |
| `crates/elf` (`anzu-elf`) | Reads Android ELF files and finds what the translator must rewrite. Host-neutral. |
| `crates/image` (`anzu-image`) | Writes and reads translated images, arm64 Mach-O bundles ([loader](loader.md)). Host-neutral. |
| `crates/interp` (`anzu-interp`) | Host-neutral AArch64 EL0 interpreter (borrowed from nixvm, MIT) with direct host memory access and real host atomics. |
| `crates/imagefs` (`anzu-imagefs`) | Read-only ext4 and EROFS partition image backends exposing files, metadata and xattrs. Host-neutral. |
| `crates/binder` (`anzu-binder`) | Binder's `/dev/binder` without a kernel driver: the protocol (commands, returns, transaction objects, `ioctl`s) and a `Device` that routes it between processes over `rsbinder-broker`. Host-neutral. |
| `crates/props` (`anzu-props`) | System properties: builds the `/dev/__properties__` files bionic reads (`property_info` and the property areas) from an image's `property_contexts` and `build.prop`, and changes values as `init`'s property service does, including its `setprop` socket protocol. Host-neutral. |
| `crates/logd` (`anzu-logd`) | `logd` stand-in: decodes `logdw` datagrams, keeps per-buffer ring stores with monotonic sequence numbers, formats `threadtime` output and filters lines for a sink. Host-neutral. |
| `crates/selinux` (`anzu-selinux`) | SELinux context lookup from an image: parses `file_contexts`, `service_contexts`, `hwservice_contexts` and `seapp_contexts` with `libselinux` precedence rules. Host-neutral. |
| `crates/translate` (`anzu-translate`) | Turns an ELF executable into an image: rewrites `svc` and `tpidr_el0` access into stubs. Host-neutral. |
| `crates/runtime` (`anzu-runtime`) | Loads an image and answers its system calls; the Darwin backend sits behind `cfg(target_vendor = "apple")`. |
| `crates/cli` (`anzu`) | Developer commands: `anzu elf`, `anzu translate`, `anzu run`, `anzu props`. |
| `experiments/tpidr-el0` (`tpidr-probe`) | Measures what the host kernel does with `TPIDR_EL0` and `TPIDR2_EL0` ([thread pointer](thread-pointer.md)). |
| `experiments/sysreg-probe` (`sysreg-probe`) | Runs the system-register reads and extension instructions Android uses on the host ([ISA usage](isa-usage.md)). |

`tests/guest` holds Linux test programs; the `guest` workflow runs them
under qemu-user and translated on arm64 macOS.
