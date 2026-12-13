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
`dispatch_sync`, Accelerate) do not write the register, but malloc reads it,
so a guest value must never be left in `TPIDR_EL0`.

### How malloc reads it

XNU puts the CPU number in bits 0–11 and the logical cluster in bits 12–19
([machine_machdep.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm64/machine_machdep.h#L32-L46)), and
libsyscall's `_os_cpu_number()` and `_os_cpu_cluster_number()` read them
with `mrs TPIDR_EL0` ([os/tsd.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libsyscall/os/tsd.h#L50-L108)).
In libmalloc-812.100.31, the newest published release (April 2026, before
macOS 27), the xzone allocator uses both as array indices:

- a zone's allocation slot, once contention has moved it off its single
  slot, is chosen by CPU or by cluster
  ([xzone_malloc.c](https://github.com/apple-oss-distributions/libmalloc/blob/libmalloc-812.100.31/src/xzone_malloc/xzone_malloc.c#L236-L263),
  [internal.h](https://github.com/apple-oss-distributions/libmalloc/blob/libmalloc-812.100.31/src/internal.h#L483-L524));
- on macOS with more than one cluster, the segment group is
  `segment_groups[front_count * clusterid + front]`
  ([xzone_malloc.c](https://github.com/apple-oss-distributions/libmalloc/blob/libmalloc-812.100.31/src/xzone_malloc/xzone_malloc.c#L331-L370); per-cluster
  groups are on by default only on macOS,
  [L8843-L8846](https://github.com/apple-oss-distributions/libmalloc/blob/libmalloc-812.100.31/src/xzone_malloc/xzone_malloc.c#L8843-L8846)).

Release builds check neither index (`xzm_debug_assert` compiles to nothing,
[xzone_inline_internal.h](https://github.com/apple-oss-distributions/libmalloc/blob/libmalloc-812.100.31/src/xzone_malloc/xzone_inline_internal.h#L43-L53)),
which is why the single-cluster runner virtual machines never crash and the
three-cluster M5 Pro can. The details differ, though: by this source, a
cluster of 255 would crash and a CPU of 4095 would not, but macOS 27.2 dies
on CPU 4095 (in `_xzm_segment_group_alloc_segment`, reading address `0x180`)
and survives cluster 255 and CPU 20. macOS 27's libmalloc is not published
yet. One explanation fits all three results, and it is only an inference:
macOS 27 derives the cluster from the CPU number through the commpage's
256-byte CPU-to-cluster table
([cpu_capabilities.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm/cpu_capabilities.h#L373); 812.100.31
already has `_malloc_get_cluster_from_cpu`,
[internal.h](https://github.com/apple-oss-distributions/libmalloc/blob/libmalloc-812.100.31/src/internal.h#L526-L534)), so CPU 20 reads an entry inside the table and
CPU 4095 reads far past the table.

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

After rewriting, the loader scans every instruction it emits and fails the
build if any `mrs` or `msr` of `TPIDR_EL0` (`S3_3_C13_C0_2`) is left, so no
image with one is packaged. A single missed `msr` would put a guest value
where host malloc reads the CPU and cluster fields as unchecked array
indices ([How malloc reads it](#how-malloc-reads-it)). The interpreter that
runs untranslated code handles the two instructions the same way as the
rewrite.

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
