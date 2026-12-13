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
`dispatch_sync`) do not write the register, and malloc keeps working when the
CPU field holds a CPU that does not exist.

## TPIDR2_EL0

On CPUs with SME (Apple M4 and later), XNU saves and restores `TPIDR2_EL0`
per thread on every context switch
([pcb.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm64/pcb.c#L292),
`machine_switch_matrix_context`). If user code can write it, the translator
could replace each `TPIDR_EL0` access one for one on such CPUs. Under the SME
ABI a non-zero `TPIDR2_EL0` means a pending lazy save of ZA, so the guest
value would have to be cleared whenever host code that may use SME runs. Not
yet measured: it needs SME hardware.

## Evidence and limits

[`experiments/tpidr-el0`](../experiments/tpidr-el0) measures all of the
above; the `tpidr probe` workflow runs it on GitHub's arm64 macOS runners
(macOS 15 and 26) and on arm64 Linux, which keeps every value and so checks
the probe. The runners are M1 virtual machines: one CPU cluster, a
virtual-machine kernel configuration and no SME. iOS builds from the same XNU
source but has not been measured on a device.
