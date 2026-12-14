# Garbage collection in the guest ART

Anzu's guest ART (issue #118: ART built for bionic from M3's sources and
patches, translated like any guest library) uses Android 17's default
collector, concurrent mark-compact (CMC), built without read barriers. CMC
needs a small part of `userfaultfd`, which the runtime emulates with
`PROT_NONE` pages, guest `SIGBUS` delivery and a second writable view of the
registered memory. Until that emulation lands, the same build runs CMC with
stop-the-world compaction, which needs no `userfaultfd` at all. Concurrent
copying (CC), the collector Android falls back to without `userfaultfd`, is
not built.

Source references are to `platform/art` at the revision `art/sources.json`
pins (`17abc0e`, build 17174557).

## What Android 17's ART does

The default collector type is CMC (`build/art.go:51`). Device builds also
compile CC with Baker read barriers (`ART_USE_READ_BARRIER`, `build/art.go:77`)
and choose one when `libart` loads (`runtime/gc/collector/mark_compact.cc:312`):

| Condition | Collector |
|---|---|
| `-Xgc:CMC` or `-Xgc:CC` on the command line | that one |
| `ro.dalvik.vm.enable_uffd_gc` (or a phenotype flag, or Android 14 and older), and the kernel passes `KernelSupportsUffd` | CMC with `userfaultfd` |
| otherwise | CC, with read barriers |

The pinned image sets `ro.dalvik.vm.enable_uffd_gc=true` in
`product/etc/build.prop`, so on a real device it runs CMC.

`KernelSupportsUffd` (`mark_compact.cc:132`) needs `MREMAP_DONTUNMAP` (kernel
5.13 or newer by `uname`, else a probe at `:91`) and a `userfaultfd` whose
`UFFDIO_API` reports `UFFD_FEATURE_SIGBUS`. Nothing else is required: minor
faults on shmem are only reported to metrics (`:389`), and `UFFDIO_MOVE` is
optional (below).

Two things follow from the choice:

- **Compiled code.** CC needs read barriers in all compiled code; CMC needs
  none. Every oat file records which in its `concurrent-copying` key, and ART
  rejects a boot image or oat file built for the other one
  (`runtime/gc/space/image_space.cc:3400`, `runtime/oat/oat_file_assistant.cc:498`).
- **The fallback inside CMC.** With
  `ro.dalvik.vm.force_cmc_stw_compaction=true` (`mark_compact.cc:121`), or
  when the `userfaultfd` call fails at heap creation (`:393`), CMC keeps
  marking concurrently but compacts in a pause (`kFallbackMode`, `:4706`).
  Same compiled code, same heap layout, no `userfaultfd`. Only the pause is
  longer.

## The build Anzu uses

`ART_DEFAULT_GC_TYPE=CMC` with `ART_USE_READ_BARRIER` off makes
`gUseUserfaultfd` a constant `true` (`runtime/read_barrier_config.h`): CC and
its read barriers are not compiled at all, and a missing or failing
`userfaultfd` lands in stop-the-world compaction rather than in another
collector. The host `dex2oat` that writes the guest's boot image runs with the
same setting, so its oat files say `concurrent-copying=false`. No read
barriers also means none of their entry points and introspection thunks has
to learn the heap window of `ART_HEAP_BASE_RELATIVE`.

## What CMC asks of the kernel

In `userfaultfd`'s SIGBUS mode a thread that touches a registered page with
no memory behind it gets `SIGBUS` (`BUS_ADRERR`, exact address) instead of
blocking. ART's handler (`MarkCompact::SigbusHandler`, `mark_compact.cc:4858`)
compacts that page itself into a per-thread buffer and installs it, then
returns, and the access is retried. The GC thread installs the other pages in
order. Nobody reads the `userfaultfd` file descriptor.

| Call | Use | Needed |
|---|---|---|
| `userfaultfd(O_CLOEXEC \| UFFD_USER_MODE_ONLY)` | one per heap, again after a zygote fork (`heap.cc:5204`) | yes |
| `UFFDIO_API` | query features, then enable `UFFD_FEATURE_SIGBUS` (`:423`) | yes |
| `UFFDIO_REGISTER` / `UNREGISTER`, `MODE_MISSING` | the moving space and each linear-alloc arena, per collection (`:5461`) | yes |
| `UFFDIO_COPY` | install a compacted page, one or several pages; partial copy with `-EAGAIN`, `EEXIST`, `ENOENT` once unregistered (`:3378`) | yes |
| `UFFDIO_ZEROPAGE` | pages past the live data (`:3261`) | yes |
| `UFFDIO_MOVE` | zero-copy install from the from-space (`:3313`) | no: used only if `UFFD_FEATURE_MOVE` is reported and `ro.hardware.virtual_device` is not `1`; the image sets it to `1` |
| `mremap(MREMAP_MAYMOVE \| MREMAP_FIXED \| MREMAP_DONTUNMAP)` | move the live pages to the from-space and leave the old range empty (`:4717`) | yes |
| `madvise(MADV_DONTNEED)` | empty a registered range so its pages fault again; release from-space | yes, with Linux's zero-fill meaning |
| `MAP_FIXED_NOREPLACE` | only without `MREMAP_DONTUNMAP` | no |

The `MMAP_TRYLOCK` modes and the 5.7 fault-retry behaviour are chosen by
kernel version; the runtime reports 6.12, so neither probe runs.

Kernel-mode accesses to a missing page fail with `EFAULT` in SIGBUS mode. ART
avoids them by touching a JNI critical array or string before handing it to a
system call (`Heap::EnsureObjectUserfaulted`, `runtime/jni/jni_internal.cc:2889`).

`madvise` is a no-op in the runtime today. ART assumes `MADV_DONTNEED` zeroes
private anonymous memory everywhere (`kMadviseZeroes`,
`libartbase/base/mem_map.h:47`; rosalloc, the bump-pointer space and the
bitmaps rely on it), so this is needed for any collector, not only CMC.

## The runtime's userfaultfd

A `userfaultfd` is an object in the guest's fd table with no data to read.
`UFFDIO_API` reports `UFFD_FEATURE_SIGBUS` only, so ART uses `UFFDIO_COPY`.

**Missing pages.** Registering a range records it in the process's
`userfaultfd` table with one state per 16 KiB page (missing, installing,
present). A missing page is `PROT_NONE` on the host; the guest's own
protection stays in the region record. Guest page size and host page size are
both 16 KiB, so every page operation maps to one host page, and unaligned
ranges are `EINVAL` as on Linux.

**Faults.** A host `SIGBUS` or `SIGSEGV` at an address in a registered range
is a `userfaultfd` fault if that page is missing. The runtime delivers guest
`SIGBUS` with `BUS_ADRERR` and the exact address, through the same path as
the guest's other synchronous signals (ART's implicit null, stack-overflow
and suspend checks need that path anyway). If the page is being installed by
another thread, the runtime waits for it and retries instead, as the kernel
does. A fault whose PC is in the runtime (a system call writing a guest
buffer) makes that call fail with `EFAULT`, as Linux does; calls that the
runtime passes to Darwin get `EFAULT` from XNU without help.

**Installing.** At registration the runtime maps the range a second time
with `mach_vm_remap(copy = false)`, a writable view only it uses.
`UFFDIO_COPY` claims the page (missing to installing, or `EEXIST`), copies
through that view, then `mprotect`s the page to the guest's protection.
Other threads see either `PROT_NONE` or the whole page, which is the
atomicity `UFFDIO_COPY` promises. A multi-page copy takes the pages one claim
at a time and stops early with the count done, as the kernel's partial copy.
`UFFDIO_ZEROPAGE` zeroes through the view, or only `mprotect`s a page known
never to have been written. The view is rebuilt when `mmap`, `mremap` or
`munmap` changes the memory behind a registered range, since ART registers
linear-alloc arenas before moving their pages away.

**The other calls.** `MREMAP_DONTUNMAP` extends `vm::move_pages`: after moving
the memory, the old range gets fresh zero memory with its old protection, or
`PROT_NONE` where it is registered. `MADV_DONTNEED` on private anonymous
memory replaces the range with fresh zero memory (`mmap` with `MAP_FIXED`),
and on a registered range also marks the pages missing.

**Threads, fork and the thread pointer.** Page claims are atomic per page, so
the GC thread and any number of faulting threads install concurrently. A
registration belongs to one process and is not inherited by a fork child
(Linux needs `UFFD_FEATURE_EVENT_FORK` for that, which ART does not ask for);
the child sees missing pages as zero pages, and the in-process fork saves and
restores host protections with the pages it saves. Fault delivery happens in
the runtime's host signal handler, which already switches the thread pointer
(TPIDR2 on the SME path) before running a guest handler; the ioctls ART makes
from its `SIGBUS` handler are ordinary nested system calls.

**iOS.** Everything above (`mprotect` of data pages, `mach_vm_remap` of the
process's own data memory, signal handlers on an alternate stack) is what the
runtime already uses on macOS; none of it needs an entitlement or executable
memory, so nothing here is known to be impossible on iOS. It has not run on
an iOS device yet. A debugger stops on
every such fault unless told to pass `SIGBUS` and `SIGSEGV`
(`process handle -p true -s false SIGBUS SIGSEGV` in lldb).

## Cost

`experiments/uffd-probe` times the pieces on GitHub's arm64 runners, per
16 KiB page, against real `userfaultfd` on Linux:

| | Linux 7.0, `userfaultfd` | macOS (Darwin 27), `PROT_NONE` + alias |
|---|---|---|
| fault + install, 1 thread | 5.6 µs | 5.0 µs |
| fault + install, 4 threads | 2.4 µs | 2.4 µs |
| install with no fault (the GC thread), 1 page | 3.7 µs | 3.7 µs |
| install with no fault, 16 pages a call | 3.4 µs | 2.5 µs |
| `MREMAP_DONTUNMAP` of 64 MiB | 60 µs | 190 µs |

The emulation costs about what the kernel does. The pages a collection
installs one by one coalesce back into a single VM entry, so the next
`mremap` stays cheap; installing by remapping a staging page instead leaves
one VM entry per page. The runners are virtual machines, so the numbers are
relative, not what an iPhone measures.

Work, in order: `MADV_DONTNEED` zero-fill and `MREMAP_DONTUNMAP` (small; CMC
already runs, stop-the-world, after these); the guest ART build settings with
#118; then the `userfaultfd` object, ioctls and fault routing, the one
delicate part (fault classification, the alias view's lifetime across
`mremap`, fork). The main risk is a missed corner of the kernel's semantics,
which shows as heap corruption far from its cause; the conformance tests and
the stop-the-world switch below are how it is caught.

## Other ART features on the same machinery

- Guest delivery of host faults: ART on arm64 also uses implicit null,
  stack-overflow and suspend checks (`SIGSEGV`) and faulting slow paths
  (`SIGILL`, `runtime/runtime.cc:2039`). The `userfaultfd` check sits in the
  same classification.
- `MADV_DONTNEED` zero-fill, for every allocator in ART and for scudo.
- `membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED)`, used for class
  initialisation and implicit suspend checks (`runtime/class_linker.cc:294`,
  `runtime/fault_handler.cc:525`); ART has a slower fallback when it fails.
- `odrefresh` compares `ro.dalvik.vm.enable_uffd_gc` with the kernel's
  support (`odrefresh/odrefresh.cc:1170`); with the runtime's `userfaultfd`
  in place both agree.

## Telling the emulation from ART

On top of the differential plan in #118: the same bionic `libart` runs CMC
with real `userfaultfd` on the Linux arm64 runner; setting
`ro.dalvik.vm.force_cmc_stw_compaction=true` switches Anzu to stop-the-world
compaction without changing anything else, so a failure that goes away there
points at the emulation; and the runtime's `userfaultfd` tests run on Linux
against the kernel too, so its error codes and partial-copy behaviour are
checked against the real thing.
