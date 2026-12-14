# Prior art

This page lists existing open-source work that Anzu can reuse for each layer,
with a verdict for each. Licences come from the project's own LICENSE or
SPDX lines. A verdict is one of:

- **reuse**: take it as a dependency;
- **borrow**: copy or adapt code, keeping its notices;
- **study**: read it for the design only;
- **build**: write our own.

Anzu is GPL-3.0-or-later, so it can take MIT, BSD, Apache-2.0, MPL-2.0,
LGPL, GPL-2.0-or-later and GPL-3.0 code. GPL-2.0-only code (Linux, QEMU,
Unicorn) and CDDL code are read-only ([CONTRIBUTING](../CONTRIBUTING.md)).

Most of these repositories are not in the GitHub project, so read them from
shallow clones (`git clone --depth 1`).

## The closest relatives

| Project | Licence | What it is | Verdict |
| --- | --- | --- | --- |
| [Fuchsia Starnix](https://fuchsia.googlesource.com/fuchsia/+/main/src/starnix) | BSD-3-Clause | A Rust implementation of the Linux UAPI that runs Android userspace on Zircon. Its `modules/` include binderfs, ashmem, procfs, selinuxfs, erofs, ext4 and inotify. `kernel/core` has the VFS, mm, tasks, signals, futex, epoll and timerfd. | **borrow**: the main reference for Android-specific kernel behaviour. Not usable as a library, because it is built on Zircon objects. |
| [Husk](https://github.com/Leviidev/Husk) | GPL-2.0-or-later | Runs Android apps' native code on iOS. Translates ELF to signed Mach-O dylibs ahead of time (`src/translation-layer-next/husk-tl-aot.c`, `-ld.c`, `-codesign.c`) and has a one-process binder (`husk-tl-binder.c`). | **borrow**: its Mach-O layout rules and `svc`/x18 rewrite patterns. Its TLS model does not fit (see below). |
| [nixvm](https://github.com/KarpelesLab/nixvm) | MIT | Rust. Runs a Linux userland with no guest kernel by emulating system calls. Has a full Armv8.0 EL0 A64 interpreter (`src/vcpu/interp*`), differentially tested against hardware. | **borrow**: the interpreter, with its software MMU replaced by direct host access. |
| [Microsoft LiteBox](https://github.com/microsoft/litebox) | MIT | A `no_std` Rust library OS: a Linux syscall shim over a platform trait, plus an x86-64 syscall rewriter. | **borrow**: the fd, fs, futex, pipe, epoll and Unix socket modules. Not usable as a dependency: it is x86-64 only, uses 4 KiB pages and runs one process. |
| [iDroid](https://github.com/tiann/iDroid) | GPL-3.0-or-later | The reverse direction (iOS on Android), with `ikernel` standing in for XNU. | **borrow**: `kernel/path.cpp` (root-confined path walk), the per-thread signal block in `signals.h`, and the Mach IPC tables as a model for binder handles. |
| [Kernarium](https://github.com/imxieyi/Kernarium) | GPL-2.0-or-later (host), Apache-2.0 (Android overlay) | User-Mode Linux on iOS, running LineageOS 24 (Android 17). | **study** its AOT design. **borrow** its Android-tree HALs. It is a second reference that runs the same Android version on iOS. |

## Loader and translator

The rewrite replaces single words in place: `svc` becomes a branch, and
`mrs`/`msr tpidr_el0` becomes a `tpidr2_el0` access or a branch. It needs no
reassembly.

| Need | Candidate | Licence | Verdict |
| --- | --- | --- | --- |
| Read ELF, write Mach-O | [`object`](https://crates.io/crates/object) 0.41 (already a dependency) | Apache-2.0 OR MIT | **reuse**. `write::macho::Encoder` and `build::macho::Builder` write the Mach-O, and `CodeSignatureEncoder` writes the signature blobs. The SHA-256 page hashes for an ad-hoc signature are ours to add. |
| Mach-O layout that dyld and AMFI accept on iOS | Husk `husk-tl-aot.c` | GPL-2.0-or-later | **borrow**. `__TEXT` must be one contiguous r-x execSeg with no hole. Writable data goes in `__DATA`. `__LINKEDIT` must hold empty chained fixups and an export trie. The image needs `LC_LOAD_DYLIB` of libSystem and an `LC_BUILD_VERSION` for the platform. |
| `svc` and x18 rewrite | Husk `husk-tl-ld.c`, `husk-tl-a64.c` | GPL-2.0-or-later | **borrow** the patterns. Each `svc` gets a per-site stub that branches to one routine saving all registers, NZCV and q8–q15. x18 is kept virtual in a thread slot found through `TPIDRRO_EL0`. Husk's one fake thread block per library does not fit Anzu's per-thread `TPIDR2_EL0` ([thread pointer](thread-pointer.md)). |
| Instruction decoding for the rewrite and its check | [`yaxpeax-arm`](https://crates.io/crates/yaxpeax-arm), [`disarm64`](https://crates.io/crates/disarm64) | 0BSD; Unlicense OR MIT | **reuse** one as the verifier's decoder. Keep encoding the few emitted forms by hand. |
| Code signing | [`apple-codesign`](https://crates.io/crates/apple-codesign) (rcodesign); [zsign](https://github.com/zhlynn/zsign); ldid | MPL-2.0; MIT; AGPL-3.0 | **reuse** rcodesign in CI to sign IPAs (M7). Run ldid only as an external tool. |
| Shipping a lot of AOT code | Kernarium `tools/aot` | GPL-2.0-or-later | **study**. It packs every library into one text-only framework, binds code to guest bytes by a hash of each page, and has per-instruction entry tables for handing over to the interpreter. The code itself assumes Kernarium's software TLB. |
| Build-time conversion | [droidrun](https://github.com/omar-brahmi/droidrun) | GPL-2.0-or-later | **study**. This Husk fork converts on a macOS runner and puts the dylibs in `Frameworks/` for the sideloader to sign. |
| Static AArch64 rewriting | ARMore, RetroWrite (MIT), ddisasm (AGPL-3.0) | — | **study** only; they reassemble, which Anzu does not need. |

dyld maps a dylib once per host process, but every guest process needs its
own writable data beside code that reaches it PC-relatively. One host
process runs many guest processes from M4 on. The options are one signed
copy per instance, or a custom loader that maps the signed file again with
`F_ADDFILESIGS_RETURN`. Neither is verified on iOS.

## Interpreter

| Candidate | Licence | Verdict |
| --- | --- | --- |
| nixvm `src/vcpu/interp*` | MIT | **borrowed** (`crates/interp`, revision `0d8142a7985750f0c95a5e6c56db06a7f640379f`). Complete EL0 A64 interpreter with bit-exact FPU honouring `FPCR`/`FPSR`, Advanced SIMD, exclusives, LSE/LSE2 (`USCAT`), AES/PMULL, SHA-1/SHA-256/SHA-512/SHA-3, CRC32, FP16, RDM, DotProd, FHM, FCMA, JSCVT, LRCPC/LRCPC2, DPB/DPB2, FlagM/FlagM2, FRINTTS, SB, DIT, BF16 and I8MM, adapted to direct host memory with real host atomics and a system-register callback. |
| [rsemu-cpu-arm](https://crates.io/crates/rsemu-cpu-arm) | MIT | **study**. An A64 interpreter aimed at full systems (MMU, PAC); a reference for features nixvm lacks. |
| Kernarium gadget engine; iSH's asbestos | GPL-2.0-or-later; GPL-3.0 | **study**. Threaded precompiled handlers that never write executable memory: the faster tier, for later. |
| dynarmic, FEX, Box64 | 0BSD, MIT, MIT | **study**. dynarmic is JIT-only. FEX and Box64 emulate x86 guests, but their host-library thunks are the pattern for interpreter↔native calls. |
| QEMU TCG/TCTI (as in VirtualAndroid-iOS), Unicorn | GPL-2.0 | read-only. |

## Linux ABI runtime

| Need | Candidate | Licence | Verdict |
| --- | --- | --- | --- |
| Overall design | [gVisor](https://github.com/google/gvisor) Sentry; Starnix; [Asterinas](https://github.com/asterinas/asterinas) | Apache-2.0; BSD-3; MPL-2.0 | **study** gVisor (it is in Go). **borrow** Starnix and Asterinas files; MPL-2.0 files keep their headers. |
| Many processes in one address space | [Occlum](https://github.com/occlum/occlum); ARC for Chrome (`src/common/process_emulator`, `src/posix_translation`) | BSD; BSD | **study**. Occlum offers spawn and no fork, which is the model Anzu needs for `sh` and `toybox` from M2 on. |
| VFS, signals, processes | [StarryOS](https://github.com/Starry-OS/StarryOS) crates `axfs-ng-vfs`, `starry-signal`, `starry-process` | Apache-2.0 | evaluate as dependencies; otherwise **borrow**. |
| Initial stack and auxv | [`kernel-elf-parser`](https://crates.io/crates/kernel-elf-parser); LiteBox `loader/{auxv,stack}.rs` | GPL-3.0-or-later OR Apache-2.0 OR MulanPSL-2.0; MIT | **reuse** or **borrow** (M1). |
| Linux ↔ Darwin flags, `stat` and signals | [noah](https://github.com/linux-noah/noah) `src/conv.c`; FreeBSD `sys/compat/linux` | MIT/GPL dual; BSD-2-Clause | **borrow**. noah targets x86-64, whose `stat` layout differs from arm64. FreeBSD has arm64 Linux support. |
| Reading image partitions | [`erofs-rs`](https://crates.io/crates/erofs-rs), [`ext4-view`](https://crates.io/crates/ext4-view) | MIT OR Apache-2.0 | **reuse**: serve files and their xattrs (SELinux labels, capabilities) straight from the image. |
| Arm64 UAPI structures on any host | bindgen with `--target aarch64-linux-android` over bionic's `libc/kernel/uapi` (Starnix's `linux_uapi` does this) | — | **build** into `tools/`. [`linux-raw-sys`](https://crates.io/crates/linux-raw-sys) picks layouts by host arch and has no binder headers, so it does not fit. |
| Library OSes with other process models | Gramine (LGPL-3.0), Darling (GPL-3.0), Wine (LGPL), Kerla (MIT/Apache-2.0) | — | **study**. |
| Kernels | Linux, LKL (GPL-2.0-only); illumos LX (CDDL); Maestro (AGPL-3.0) | — | read only. |

Conformance tests can run as guest programs, which avoids writing a test
suite:

- the gVisor syscall tests (Apache-2.0), built statically with the NDK, with
  a per-test expectations file as Fuchsia keeps them;
- `bionic-unit-tests-static`;
- LTP from AOSP `external/ltp` (GPL-2.0), run but never linked.

## Binder, shared memory and Darwin primitives

| Need | Candidate | Licence | Verdict |
| --- | --- | --- | --- |
| `/dev/binder` without a driver | Starnix `modules/binderfs` (about 10k lines) | BSD-3-Clause | **borrow**. Covers PTR/FDA objects, security contexts, `SET_CONTEXT_MGR_EXT`, freeze and extended errors, all of which Android 17's libbinder uses. |
| Binder routing state | [rsbinder](https://github.com/hiking90/rsbinder) `rsbinder-broker` | Apache-2.0 | **reuse** or **borrow**. Pure routing logic with no I/O: thread selection, nested calls, handles, refcounts, death notices and fd passing. It is experimental and has its own wire format, so a `BINDER_WRITE_READ` front end goes on top. rsbinder's kernel-protocol client can drive the emulated device in Linux CI tests. |
| Minimal one-process binder on iOS | Husk `husk-tl-binder.c` | GPL-2.0-or-later | **study**. It proves the shape works on iOS. |
| RPC binder (`RpcSession`) | AOSP libbinder | Apache-2.0 | not relevant: the guest speaks the kernel protocol. |
| ashmem | — | — | **skip**. Android 17 runs on memfd alone with `sys.use_memfd=true` (Kernarium's LineageOS 24 product does this), so implement memfd with seals. |
| memfd aliasing on Darwin | `mach_make_memory_entry_64` + `vm_map` (declared through the `mach2` crate), or an unlinked temporary file mapped shared | Apple APIs | **build**. |
| futex | Starnix `futex_table.rs`; Husk `husk-tl-bionic-io.c` | BSD-3; GPL-2.0-or-later | **borrow**. Key the table by guest address and park each waiter on its own primitive, so a signal can interrupt the wait. `os_sync_wait_on_address` (public, iOS 17.4 and macOS 14.4) is an optional fast path. Avoid the private `__ulock_*` calls. |
| epoll, eventfd, timerfd, signalfd, pidfd | Starnix `epoll.rs`, `eventfd.rs`, `timer.rs`, `pidfd.rs` | BSD-3 | **borrow**. Guest fds are runtime objects, so these sit on a waiter queue in host-neutral Rust. [epoll-shim](https://github.com/jiixyj/epoll-shim) (MIT) only wraps host kqueue fds. |
| Host socket readiness | [`mio`](https://crates.io/crates/mio), [`polling`](https://crates.io/crates/polling) | MIT; Apache-2.0 OR MIT | **reuse** in the Darwin backend. |
| Signals inside one process | iDroid `signals.h`; Starnix `signal_handling.rs`; Go's iOS runtime (thread exception ports) | GPL-3.0; BSD-3; BSD | **borrow**. Keep pending and blocked sets per thread and deliver on the translated-`svc` return path. Interrupt threads that never make syscalls with a reserved host signal. Mach exception ports work on iOS. |

## ART

| Candidate | Licence | Verdict |
| --- | --- | --- |
| [art-darwin](https://github.com/tiann/art-darwin) | Apache-2.0 (own code); AOSP parts keep theirs | **reuse** the patches and port them to Android 17. About 2,400 patch lines and 1,000 lines of Darwin adapters. 45 of the 47 ART files they touch still exist at `android-17.0.0_r2`. Its inputs are private archives, but every one is a `git archive` of a pinned AOSP project, so all can be rebuilt. |
| AOSP host ART on Darwin | Apache-2.0 | **study**. `art_defaults` sets `darwin: { enabled: false }` in Android 17, and only the dex tools still build. |

Points for M3:

- **Boot image.** art-darwin runs without a boot image, but the system image's
  `boot*.art`/`.oat` assume stock reference encoding and ArtMethod layout.
  Starting a whole framework with no image would be very slow. So a patched
  host `dex2oat` must generate a boot image with no compiled code for the
  patched runtime.
- **nterp.** It is assembly inside libart, not JIT, and Android 17 supports it
  on arm64. It needs the high-heap base added to reference loads.
- **Boot jars.** They must match libart exactly. The development image's
  `com.google.android.art` comes from unpublished branches, so take the jars
  from the same AOSP tree as libart.

## Graphics, audio, input, sensors

The emulator image's vendor partition is goldfish (ranchu), Apache-2.0,
from `device/generic/goldfish`. Its HALs speak to simple device files, and
Anzu's runtime can serve those files directly. The AOSP build is Cuttlefish
instead: its graphics go over virtio-gpu, see [graphics](graphics.md); its
other HALs are not surveyed yet.

| HAL | Talks to | Anzu provides |
| --- | --- | --- |
| hwc3 composer and ranchu gralloc | gfxstream renderControl over `/dev/goldfish_pipe` (with `ro.boot.hardware.gltransport=pipe`), `/dev/goldfish_sync` | a pipe fd type, sync fences, and a gfxstream host renderer |
| sensors, GNSS | `qemud:sensors`, `qemud:gps` pipe services, text protocol | services backed by Core Motion and Core Location |
| audio (HIDL 7.1) | tinyalsa on `/dev/snd/*` | a minimal ALSA PCM and control ioctl set on Core Audio |
| input | evdev, with the `.idc` files already in the image | evdev nodes fed by touch and keyboard |

| Candidate | Licence | Verdict |
| --- | --- | --- |
| [gfxstream](https://github.com/google/gfxstream) (moved from AOSP to GitHub) | Apache-2.0 | **reuse**: the host renderer. |
| ANGLE (Metal backend); MoltenVK | BSD; Apache-2.0 | **reuse**. |
| [VirtualAndroid-iOS](https://github.com/zinman17/VirtualAndroid-iOS) `gfx/libva_gfx` | Apache-2.0 | **borrow**. Already hosts gfxstream, ANGLE Metal and MoltenVK on iPhone, with goldfish sync and zero-copy IOSurface to `CAMetalLayer`. Its `VaGfxEngineOps` table is the seam where the runtime plugs in. Its emulator engine is GPL-2.0 QEMU and stays out. |
| KosmicKrisp (Mesa Vulkan on Metal) | MIT | **reuse** later, through Kernarium's iOS patch series. It needs Metal 4 and does not run in the Simulator. |
| Kernarium Android overlay (sensors, thermal, vibrator, GNSS, audio, minigbm, drm_hwcomposer, Venus) | Apache-2.0 | **borrow** when Anzu builds its own image. |
| SwiftShader; Mesa llvmpipe | Apache-2.0; MIT | not on a device: both need JIT. llvmpipe is usable in the Simulator. |
| Twoyi's `libOpenglRender` | closed binary | off-limits. |

## AOSP sources and prebuilts

- Android 17 source is public. `android-latest-release` points to
  `android17-qpr2-release`, tags `android-17.0.0_r1` and `_r2` exist, and AOSP
  now publishes source twice a year.
- [ci.android.com](https://ci.android.com) publishes
  `aosp_cf_arm64_only_phone-userdebug` on `aosp-android-latest-release`. These
  are Android 17 QPR2 builds with 16 KB-ready ELFs. They include the image,
  `target_files`, unstripped symbols, `art_release.zip` (`dex2oat`, boot jars)
  and `otatools.zip`. The 16 KB goldfish targets are not published.
- No licence or terms are stated for CI artifacts. Use them for development
  and ship our own builds.
