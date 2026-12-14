# Processes and threads

Every guest process and thread of one Android system lives inside one host
process, on macOS and on iOS alike, since iOS gives an app neither `fork` nor
a second process. Threads, in-process `execve` and the split between
per-thread and per-process state (`Task` and `Process` in
`crates/runtime/src/darwin/task.rs`) are implemented; `fork` follows in the
order below. Until then a guest `fork` on macOS is a host `fork`, and there
is one `Process`.

## Costs

- One crash in the runtime takes the whole Android system down.
- All guest processes share one address space, so there is no memory
  isolation between them: Android's app sandbox does not hold.

## Model

| Guest | Host |
| --- | --- |
| process | a `Process` in the runtime: pid, parent, credentials, working directory, descriptor table, signal actions, its mappings, its binder processes |
| thread | a host thread running a `Task`: tid, signal mask and pending signals, alternate stack, thread pointer, whether it is in runtime code |
| pid and tid | numbers the runtime hands out |
| memory | one address space; each `Process` owns the ranges it mapped, and they go when it exits |

## Threads

The system-call entry and the host signal handler find the current `Task`
through a host TSD key ([loader](loader.md#signals-and-processes-m2)).
`clone(CLONE_THREAD)` starts a host thread at the child stack with the new
thread pointer, the caller's signal mask and no alternate stack, honouring
`CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID`. The
first thread's tid is the pid; later tids start at 100000, above every Darwin
pid. `exit` ends one thread, on host stack so that its guest stack is free
once its tid word reads zero; the process ends with its last thread.
`exit_group` ends every thread.

Asynchronous host signals reach only the first thread. A signal for another
thread is queued in its `Task`, and the thread is woken with Darwin's
`SIGINFO`, which Linux lacks.

The futex table and wait queues (`crates/runtime`) are shared by all
processes and keyed by address, since every guest address means the same
memory everywhere.

## Processes without `fork`

`clone` without `CLONE_VM` works the way Android uses it, followed by
`execve`:

1. The parent's threads stop. The child runs as a new `Process` on the
   calling thread's stack, with a copy of the descriptor table.
2. The parent's private writable mappings are made read-only. The first
   write to a page saves its contents, then makes it writable again.
3. When the child calls `execve`, or exits before it, every saved page is
   put back, the parent's protections are restored and the parent resumes,
   with the child's pid as the result. The child continues in its new image.

Shared mappings (`MAP_SHARED` files, ashmem and memfd regions, binder
buffers, the mapped boot image) are not protected or saved: the child's
writes to them are real and stay, as with a real `fork`. While the parent is
stopped, other processes keep running; they see its shared mappings as the
child leaves them and none of the child's private writes, and a binder call
to the parent waits until it resumes.

This keeps bionic's `fork` intact, including the atfork handlers and the
cached pid it writes in the child. A child that keeps running without
`execve` cannot work this way. In Android that is zygote, which is replaced
instead: the zygote stand-in (M5) starts each app as a new process whose ART
VM shares the mapped boot image, as the [architecture](architecture.md)
describes. `vfork` and `posix_spawn` take the same path without the write
tracking.

## `execve`

In-process `execve` first checks that the program and its interpreter are
translated for this run's thread-pointer mode; a failure there returns
`ENOEXEC`. Past that point a failure kills the process, as on Linux. It
then ends the other threads (one in guest code leaves at once on a wake-up
signal, one in the runtime at its system call's return, a `futex` wait is
interrupted), unmaps every recorded mapping, closes close-on-exec
descriptors, puts caught signals back to their default action, drops the
alternate stack, applies the credential rules, and loads the new program and
its interpreter as the runtime loads the first one. The pid stays, and the
calling thread's id becomes the pid. The mask and ignored signals carry
over.

## Mappings

The runtime records what the guest maps (`crates/runtime/src/mm.rs`): each
range's protection, whether it is shared, and the file or name behind it,
split and joined as Linux splits and joins its areas. Fork emulation saves
the private writable ranges it lists, and `execve` unmaps what it lists.
The runtime's own memory, such as host thread stacks, is not in it. Each
`Process` has its own record.

## Credentials

User and group ids, supplementary groups, capabilities and securebits are
the runtime's (`crates/runtime/src/cred.rs`), changed by Linux's rules, so
`init` can drop to other users and keep chosen capabilities while the host
process keeps its own ids. A program starts with the host's real ids, or
those `anzu run --uid` gives; root starts with every capability. File
permission checks are still the host's.

## Descriptors and binder

Each `Process` maps guest descriptors to open files, so two processes can
both have descriptor 3. The table is the guest's own
(`crates/runtime/src/fdtable.rs`): the runtime's host descriptors, its
standard streams included, never show through, `dup` shares one open file,
and every host descriptor is close-on-exec, with the guest's flag kept in
the table. An open file is a host descriptor or a runtime object (binder,
eventfd, epoll, a pipe end). There is one binder `Device` per device file
for the whole host process, and binder's thread ids are the runtime's tids.

## Order

1. Per-thread state (done).
2. Guest threads and `futex` (done).
3. The guest's own descriptor table, the record of mappings, and
   credentials (done).
4. In-process `execve` (done), then `clone` without `CLONE_VM` and `wait4`
   on runtime pids; host `fork` leaves the runtime.
5. The image's `servicemanager` and a client in one host process, over
   binder, with `epoll` wired to binder.
