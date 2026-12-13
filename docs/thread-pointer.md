# Thread pointer

Android code finds its thread through `TPIDR_EL0`: bionic's TLS slots (the
stack canary in slot 5, ART's thread in slot 7) and ELF TLS sit at fixed
offsets from it. On Apple arm64 that register belongs to the kernel and to
libSystem, so the translator rewrites every `mrs` and `msr` of `TPIDR_EL0`:
on CPUs with SME into the same access to `TPIDR2_EL0`, elsewhere into a call
to a stub.

## What XNU does with TPIDR_EL0

XNU keeps the current CPU number (bits 0–11) and cluster (bits 12–19) in
`TPIDR_EL0` for libSystem's `_os_cpu_number()`
([os/tsd.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libsyscall/os/tsd.h#L72)). Darwin's own TLS
is `TPIDRRO_EL0`, which user code can read but not write. A value user code
writes to `TPIDR_EL0` is lost:

- **up to xnu-12377.81** (macOS 15 and earlier, early macOS 26): on every
  return to user space, so after any system call, fault, signal or
  interrupt ([locore.s](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/osfmk/arm64/locore.s#L1483),
  `return_to_user`);
- **from xnu-12377.101**: on every context switch, where only a
  preserve-`x18` flag is carried per thread
  ([pcb.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm64/pcb.c#L365),
  `machine_switch_cpu_data`). It survives a system call, fault or signal
  that does not block, but not preemption, sleeping or yielding.

A new thread and a fork child start with the CPU data, not their creator's
value. Darwin's libraries (malloc, pthread mutexes, `os_unfair_lock`,
`dispatch_sync`, Accelerate) do not write the register, but malloc reads it:
on an M5 Pro, macOS 27's malloc crashes when the CPU field holds a CPU
number that does not exist (4095), though not on a three-CPU macOS 27
virtual machine. A guest value must never be left in `TPIDR_EL0`.

## TPIDR2_EL0

On CPUs with SME (Apple M4, A18 and later), XNU saves and restores
`TPIDR2_EL0` per thread on every context switch
([pcb.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm64/pcb.c#L292),
`machine_switch_matrix_context`;
[sme.md](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/doc/arm/sme.md),
"Context switching"), whether or not the thread uses SME. User code can read
and write it, a new thread starts with zero, and a fork child keeps its
parent's value. Measured on an M5 Pro under macOS 27, every value written
survived system calls, faults, signals, yields, sleeps and QoS changes.

The SME ABI already owns the register, though
([AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst),
"ZA lazy saving"): a non-zero `TPIDR2_EL0` points at a lazy-save block, and
whenever ZA is off it must be zero. Code that turns ZA on first commits the
pending save: compiler-rt's
[`__arm_tpidr2_save`](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/builtins/aarch64/sme-abi.S)
reads 16 bytes at that address and aborts if its reserved bytes are not
zero, and `__arm_za_disable` then writes zero. Accelerate's `cblas_sgemm`
crashes with `SIGSEGV` when called with a guest value in the register. XNU's
signal delivery neither saves nor clears it
([unix_signal.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/dev/arm/unix_signal.c)).

## Design

The runtime picks one of two paths per device at startup, and the loader
rewrites accordingly.

- **SME path:** `mrs xN, tpidr_el0` becomes `mrs xN, tpidr2_el0` and
  `msr tpidr_el0, xN` becomes `msr tpidr2_el0, xN`, one instruction for one.
  Writes are rewritten too, because a guest value in `TPIDR_EL0` would be
  read by host malloc. The runtime then owns `TPIDR2_EL0` while guest code
  runs:
  - every transition from guest to host code (an emulated system call, a
    host library or HAL call) saves it in the thread's runtime record and
    writes zero; the return to guest code writes it back;
  - the host's signal handler does the same before it runs host code, and
    restores the guest value before it returns or delivers a guest signal;
  - emulated `clone` with `CLONE_SETTLS` writes the new thread's TLS value
    into `TPIDR2_EL0` before the thread first runs guest code, since XNU
    starts it at zero.

  Guest code that uses SME itself (`smstart`, ZA) cannot run on this path,
  because the register no longer holds its lazy-save pointer.
- **Stub path**, on CPUs without SME (M1 to M3, A17 Pro and earlier) or when
  the check below fails: each access becomes a branch to a per-site stub
  that reads or writes the guest thread pointer in host-kept per-thread
  storage, reached through `TPIDRRO_EL0`, and branches back.

The runtime uses the SME path only when `hw.optional.arm.FEAT_SME` is 1,
`hw.optional.arm.sme_max_svl_b` is non-zero and a read of `TPIDR2_EL0`
under a `SIGILL` handler succeeds.

## iOS

| Chip | SME | Devices |
| --- | --- | --- |
| A17 Pro and earlier | no | iPhone 15 Pro and earlier |
| A18, A18 Pro | SME2 | iPhone 16 family |
| A19, A19 Pro | SME2.1 | iPhone 17 family |
| M4, M5 | SME2 / SME2.1 | iPad Pro (M4, M5) |

The table follows LLVM's CPU definitions, which make `apple-a18` an alias of
`apple-m4` and `apple-a19` of `apple-m5`
([AArch64Processors.td](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/AArch64/AArch64Processors.td));
Arm has run SME2 code in an app on an A18 Pro
([Arm blog](https://developer.arm.com/community/arm-community-blogs/b/mobile-graphics-and-gaming-blog/posts/building-img2latex-the-arm-sme2-speedup-already-on-the-phone)).
XNU's SME support (`osfmk/arm64/sme.c`, the context switch above) is not
specific to macOS, but the public source ships no iPhone or iPad
configurations, so per-thread `TPIDR2_EL0` on iOS is expected, not seen. Arm
also reports iOS versions that announce SME2 but trap its instructions, hence
the runtime check above.

## Evidence and limits

[`experiments/tpidr-el0`](../experiments/tpidr-el0) measures all of the
above; the `tpidr probe` workflow runs it on GitHub's arm64 macOS runners
(macOS 15 and 26) and on arm64 Linux, which keeps every value and so checks
the probe. The runners are virtual machines on M1-class hosts (macOS 15, 26
and 27): one CPU cluster, a virtual-machine kernel configuration and no SME.
The `TPIDR2_EL0` results and the malloc crash come from an M5 Pro under
macOS 27.2 (xnu-13432.41). No iPhone or iPad has been measured.
