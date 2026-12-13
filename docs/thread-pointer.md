# Thread pointer

Android code finds its thread through `TPIDR_EL0`: bionic's TLS slots (the
stack canary in slot 5, ART's thread in slot 7) and ELF TLS sit at fixed
offsets from it. On Apple arm64 that register belongs to the kernel, so the
translator rewrites every `mrs` and `msr` of `TPIDR_EL0`, and the guest
thread pointer lives in per-thread storage that the host keeps.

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
`dispatch_sync`) do not write the register. A CPU field that names a core the
machine does not have is mostly harmless, but not always: on macOS 27.2
(xnu-13432.41.4) the probe's child dies of `SIGSEGV` in
`_xzm_segment_group_alloc_segment` with the CPU number 4095, while the
cluster field 255 and the CPU number 20 survive. CI's macOS 15 and 26
runners ran the same child with 4095 and it exited cleanly.

## TPIDR2_EL0

On CPUs with SME (Apple M4 and later), XNU saves and restores `TPIDR2_EL0`
per thread on every context switch
([pcb.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm64/pcb.c#L292),
`machine_switch_matrix_context`). If user code can write it, the translator
could replace each `TPIDR_EL0` access one for one on such CPUs.

The SME ABI already owns the register, though
([AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst),
"ZA lazy saving"): a non-zero `TPIDR2_EL0` points at a lazy-save block, and
whenever ZA is off it must be zero. Code that turns ZA on first commits the
pending save: compiler-rt's
[`__arm_tpidr2_save`](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/builtins/aarch64/sme-abi.S)
reads 16 bytes at that address and aborts if its reserved bytes are not
zero, and `__arm_za_disable` then writes zero. So host code that may use ZA,
Accelerate's BLAS on SME CPUs among it, must never run with a guest value in
`TPIDR2_EL0`: the runtime would clear it on every guest-to-host transition
and restore it on the way back, and guest code built for SME could not run.
XNU's signal delivery neither saves nor clears it
([unix_signal.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/dev/arm/unix_signal.c)),
so a signal handler that reaches such host code needs the same care.

Measured on a Mac17,9 (M5 Pro) running macOS 27.2 (xnu-13432.41.4): user code
can write `TPIDR2_EL0`, and XNU keeps it per thread through every event the
probe tries, `nanosleep` and `sched_yield` included, so it survives context
switches. A new thread starts at zero, and a fork child keeps its creator's
value. Accelerate's `cblas_sgemm` faults (`SIGSEGV`) when the register holds
a guest value, as the ABI above predicts.

## Evidence and limits

[`experiments/tpidr-el0`](../experiments/tpidr-el0) measures all of the
above; the `tpidr probe` workflow runs it on GitHub's arm64 macOS runners
(macOS 15 and 26) and on arm64 Linux, which keeps every value and so checks
the probe. The runners are M1 virtual machines: one CPU cluster, a
virtual-machine kernel configuration and no SME. iOS builds from the same XNU
source but has not been measured on a device.
